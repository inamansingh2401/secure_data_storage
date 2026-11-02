"""Bounded, read-only discovery of mounted Windows removable volumes."""

from __future__ import annotations

import ctypes
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DriveVault:
    drive: Path
    vaults: tuple[Path, ...]
    can_create: bool


def removable_drives() -> tuple[Path, ...]:
    if sys.platform != "win32":
        return ()
    kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    kernel.GetLogicalDrives.restype = ctypes.c_uint32
    kernel.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    kernel.GetDriveTypeW.restype = ctypes.c_uint
    mask = kernel.GetLogicalDrives()
    return tuple(Path(f"{chr(65 + index)}:\\") for index in range(26)
                 if mask & (1 << index) and
                 kernel.GetDriveTypeW(f"{chr(65 + index)}:\\") == 2)


def inspect_drive(drive: Path) -> DriveVault:
    """Find vaults at the volume root or one folder below it.

    A bounded scan avoids walking untrusted trees or following junctions.
    A pre-existing SafeVault folder without a vault must never be overwritten.
    """
    root = Path(drive)
    vaults = []
    if (root / "header.json").is_file():
        vaults.append(root)
    try:
        for index, child in enumerate(root.iterdir()):
            if index >= 512:
                return DriveVault(root, tuple(vaults), False)
            try:
                if child.is_dir() and not child.is_symlink() and (child / "header.json").is_file():
                    vaults.append(child)
            except OSError:
                continue
    except OSError:
        return DriveVault(root, tuple(vaults), False)
    target = root / "SafeVault"
    try:
        can_create = not target.exists() or (target.is_dir() and not target.is_symlink() and not any(target.iterdir()))
    except OSError:
        can_create = False
    return DriveVault(root, tuple(vaults), can_create)
