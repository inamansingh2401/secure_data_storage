"""Non-destructive storage smoke test on an explicitly selected removable drive.

Only a uniquely named folder made by this run is written on the drive. This
does not test hot removal, device identity, or the Windows service.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

from secure_pendrive.engine import Container, ContainerError


_PREFIX = "SPV-Physical-Smoke-"
_MARKER = ".spv-smoke-marker"


def _removable_root(value: str) -> Path:
    if sys.platform != "win32" or len(value) != 3 or value[1:] != ":\\" or not value[0].isalpha():
        raise ValueError("Pass a Windows removable drive root such as F:\\")
    root = Path(value.upper())
    kernel32 = ctypes.WinDLL("Kernel32.dll")
    kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetDriveTypeW.restype = ctypes.c_uint
    if kernel32.GetDriveTypeW(str(root)) != 2 or not root.is_dir():
        raise ValueError("The selected drive is not a mounted removable drive")
    return root


def _cleanup(folder: Path, parent: Path, token: str) -> None:
    if not folder.exists():
        return
    if (folder.parent.resolve() != parent.resolve() or
            not folder.name.startswith(_PREFIX) or
            (folder / _MARKER).read_text(encoding="ascii") != token):
        raise RuntimeError(f"Refusing to remove unexpected test folder: {folder}")
    shutil.rmtree(folder)


def run(root: Path) -> None:
    token = secrets.token_hex(16)
    device_folder = root / (_PREFIX + token)
    local_parent = Path(tempfile.gettempdir())
    local_folder = local_parent / (_PREFIX + token)
    device_folder.mkdir()
    local_folder.mkdir()
    (device_folder / _MARKER).write_text(token, encoding="ascii")
    (local_folder / _MARKER).write_text(token, encoding="ascii")
    vault = None
    try:
        source = local_folder / "sample.bin"
        source.write_bytes(os.urandom(4 * 1024 * 1024 + 257))
        expected = hashlib.sha256(source.read_bytes()).digest()
        password = secrets.token_urlsafe(12)
        next_password = secrets.token_urlsafe(12)
        vault, recovery = Container.create(device_folder / "vault", password)
        vault.import_file(source, "sample.bin")
        vault.verify()
        if not vault.guard.check():
            raise ContainerError("USB session identity changed during the test")
        exported = local_folder / "exported.bin"
        vault.read_file("sample.bin", exported)
        if hashlib.sha256(exported.read_bytes()).digest() != expected:
            raise ContainerError("USB file round trip did not match")
        password_view = Container.unlock(vault.root, password=password)
        recovery_view = Container.unlock(vault.root, recovery=recovery)
        try:
            password_view.verify()
            recovery_view.verify()
        finally:
            password_view.close()
            recovery_view.close()
        vault.change_password(password, next_password)
        vault.create_backup(local_folder / "backup")
        Container.restore_backup(local_folder / "backup", local_folder / "restored",
                                 next_password, recovery)
        restored = Container.unlock(local_folder / "restored", password=next_password)
        try:
            restored.verify()
            restored.read_file("sample.bin", local_folder / "restored.bin")
        finally:
            restored.close()
        if hashlib.sha256((local_folder / "restored.bin").read_bytes()).digest() != expected:
            raise ContainerError("Backup restore did not match")
        print("PASS: removable-drive write, two-chunk round trip, credentials, session guard, backup and restore")
    finally:
        if vault is not None:
            vault.close()
        _cleanup(device_folder, root, token)
        _cleanup(local_folder, local_parent, token)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("drive", help="Mounted removable drive root, for example F:\\")
    args = parser.parse_args()
    run(_removable_root(args.drive))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
