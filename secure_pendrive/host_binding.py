"""Per-user location binding for a registered trusted USB container.

The volume GUID selects a Windows mount, not a cryptographic device identity.
The CNG proof and authenticated host envelope remain the unlock authority.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import secrets
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

from .engine import Container, ContainerError, MAX_HEADER_BYTES, _bounded_bytes, _encode

_HEX_ID = re.compile(r"[0-9a-f]{32}\Z")
_GUID_PREFIX = "\\\\?\\Volume{"
_MAX_BINDING_BYTES = 4096
_MAX_BINDINGS = 32


def _drive_root(letter: str) -> Path:
    if not isinstance(letter, str) or len(letter) != 1 or not letter.isalpha() or not letter.isascii():
        raise ContainerError("Invalid drive letter")
    return Path(letter.upper() + ":\\")


def removable_volume_guid(letter: str) -> str | None:
    """Return the canonical GUID path only for a mounted removable drive."""
    if sys.platform != "win32":
        return None
    root = _drive_root(letter)
    dll = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    dll.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    dll.GetDriveTypeW.restype = ctypes.c_uint
    dll.GetVolumeNameForVolumeMountPointW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    dll.GetVolumeNameForVolumeMountPointW.restype = ctypes.c_int
    if dll.GetDriveTypeW(str(root)) != 2:
        return None
    output = ctypes.create_unicode_buffer(50)
    if not dll.GetVolumeNameForVolumeMountPointW(str(root), output, len(output)):
        return None
    value = output.value
    if not value.startswith(_GUID_PREFIX) or not value.endswith("}\\"):
        return None
    try:
        parsed = uuid.UUID(value[len(_GUID_PREFIX):-2])
    except ValueError:
        return None
    return _GUID_PREFIX + str(parsed) + "}\\"


@dataclass(frozen=True)
class HostBinding:
    container_id: str
    registration_id: str
    volume_guid: str
    parts: tuple[str, ...]

    @classmethod
    def parse(cls, value: object) -> "HostBinding":
        if not isinstance(value, dict) or set(value) != {"version", "container_id", "registration_id", "volume_guid", "parts"}:
            raise ContainerError("Invalid host binding")
        if type(value["version"]) is not int or value["version"] != 1:
            raise ContainerError("Unsupported host binding")
        cid, rid, guid, parts = (value[name] for name in ("container_id", "registration_id", "volume_guid", "parts"))
        if (not isinstance(cid, str) or not _HEX_ID.fullmatch(cid) or
                not isinstance(rid, str) or not _HEX_ID.fullmatch(rid) or
                not isinstance(guid, str) or not guid.startswith(_GUID_PREFIX) or not guid.endswith("}\\")):
            raise ContainerError("Invalid host binding identity")
        try:
            if guid != _GUID_PREFIX + str(uuid.UUID(guid[len(_GUID_PREFIX):-2])) + "}\\":
                raise ValueError()
        except ValueError as exc:
            raise ContainerError("Invalid host binding volume") from exc
        if (not isinstance(parts, list) or not 1 <= len(parts) <= 32 or
                any(not isinstance(part, str) or not part or len(part) > 255 or
                    part in (".", "..") or any(c in part for c in "\\/:\x00") or
                    any(ord(c) < 32 for c in part) for part in parts)):
            raise ContainerError("Invalid host binding path")
        return cls(cid, rid, guid, tuple(parts))

    def record(self) -> dict:
        return {"version": 1, "container_id": self.container_id,
                "registration_id": self.registration_id, "volume_guid": self.volume_guid,
                "parts": list(self.parts)}

    def path_on_drive(self, letter: str) -> Path | None:
        if removable_volume_guid(letter) != self.volume_guid:
            return None
        root = _drive_root(letter)
        candidate = root.joinpath(*self.parts)
        try:
            if not candidate.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
                return None
            header = json.loads(_bounded_bytes(candidate / "header.json", MAX_HEADER_BYTES))
            if not isinstance(header, dict):
                return None
            host = header.get("host")
            if (header.get("container_id") != self.container_id or
                    not isinstance(host, dict) or host.get("registration_id") != self.registration_id):
                return None
        except (OSError, ValueError, TypeError, RuntimeError, ContainerError):
            return None
        return candidate


def binding_for(container: Container) -> HostBinding:
    container._check_session()
    host = container.header.get("host")
    if not isinstance(host, dict) or container.header.get("header_mac_version") != 1:
        raise ContainerError("Register the trusted host before binding this USB")
    path = container.root.resolve(strict=True)
    if not path.drive or len(path.drive) != 2:
        raise ContainerError("The container must be on a mounted removable drive")
    root = _drive_root(path.drive[0])
    guid = removable_volume_guid(path.drive[0])
    if guid is None or not path.is_relative_to(root):
        raise ContainerError("The container must be on a mounted removable drive")
    parts = path.relative_to(root).parts
    return HostBinding.parse({"version": 1, "container_id": container.cid.hex(),
                              "registration_id": host["registration_id"],
                              "volume_guid": guid, "parts": list(parts)})


class HostBindingStore:
    def __init__(self, root: Path | None = None):
        if root is None:
            local = os.environ.get("LOCALAPPDATA")
            if not local:
                raise ContainerError("Local Windows user profile is unavailable")
            root = Path(local) / "SecurePendrivePrototype" / "host-bindings"
        self.root = Path(root)

    def _path(self, container_id: str) -> Path:
        if not _HEX_ID.fullmatch(container_id):
            raise ContainerError("Invalid container identity")
        return self.root / (container_id + ".json")

    def save(self, binding: HostBinding) -> None:
        validated = HostBinding.parse(binding.record())
        payload = _encode(validated.record())
        if len(payload) > _MAX_BINDING_BYTES:
            raise ContainerError("Trusted-host binding path is too long")
        self.root.mkdir(parents=True, exist_ok=True)
        target = self._path(validated.container_id)
        pending = target.with_name(target.name + ".pending-" + secrets.token_hex(8))
        try:
            with pending.open("xb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(pending, target)
        finally:
            pending.unlink(missing_ok=True)

    def bindings(self, *, strict: bool = False) -> list[HostBinding]:
        if self.root.is_symlink():
            if strict:
                raise ContainerError("Trusted-host binding directory is a link")
            return []
        if not self.root.is_dir():
            if strict and self.root.exists():
                raise ContainerError("Trusted-host binding directory is damaged")
            return []
        paths = sorted(self.root.glob("*.json"))
        if len(paths) > _MAX_BINDINGS:
            raise ContainerError("Too many trusted-host bindings")
        found = []
        for path in paths:
            try:
                binding = HostBinding.parse(json.loads(_bounded_bytes(path, _MAX_BINDING_BYTES)))
                if path.name == binding.container_id + ".json":
                    found.append(binding)
                elif strict:
                    raise ContainerError("Trusted-host binding identity does not match its filename")
            except (OSError, ValueError, TypeError, ContainerError):
                if strict:
                    raise ContainerError("Trusted-host binding is damaged")
        return found

    def delete(self, container_id: str) -> None:
        self._path(container_id).unlink(missing_ok=True)
