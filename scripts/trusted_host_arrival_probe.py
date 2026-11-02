"""Exercise service -> USB arrival -> trusted-host MEK unlock on a test vault."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QApplication, QWidget

from secure_pendrive.device_events import WindowsVolumeFilter
from secure_pendrive.engine import Container
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, key_name
from secure_pendrive.service_ipc import ServiceEventServer, running_service_pid

from .physical_usb_smoke import _MARKER, _PREFIX, _cleanup, _removable_root


def _volume_guid(root: Path) -> str | None:
    if sys.platform != "win32":
        return None
    dll = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    dll.GetVolumeNameForVolumeMountPointW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    dll.GetVolumeNameForVolumeMountPointW.restype = ctypes.c_int
    output = ctypes.create_unicode_buffer(50)
    if not dll.GetVolumeNameForVolumeMountPointW(str(root), output, len(output)):
        return None
    return output.value


def _mounted_root(guid: str) -> Path | None:
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        root = Path(letter + ":\\")
        if _volume_guid(root) == guid:
            return root
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("drive", help="Mounted removable drive root, for example F:\\")
    parser.add_argument("--seconds", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 300:
        parser.error("Duration must be 1–300 seconds")
    if running_service_pid() is None:
        raise RuntimeError("The temporary Windows service must be running")
    root = _removable_root(args.drive)
    guid = _volume_guid(root)
    if guid is None:
        raise RuntimeError("Could not identify the mounted USB volume")
    token = secrets.token_hex(16)
    folder = root / (_PREFIX + token)
    local_parent = Path(tempfile.gettempdir())
    local_folder = local_parent / (_PREFIX + token)
    folder.mkdir()
    local_folder.mkdir()
    (folder / _MARKER).write_text(token, encoding="ascii")
    (local_folder / _MARKER).write_text(token, encoding="ascii")
    prior_local_app_data = os.environ.get("LOCALAPPDATA")
    os.environ["LOCALAPPDATA"] = str(local_folder / "profile")
    vault = None
    opened = None
    registration_id = None
    server = None
    try:
        password = secrets.token_urlsafe(12)
        vault, recovery = Container.create(folder / "vault", password)
        source = local_folder / "sample.bin"
        source.write_bytes(secrets.token_bytes(1024))
        expected = hashlib.sha256(source.read_bytes()).digest()
        vault.import_file(source, "sample.bin")
        registration_id = bytes.fromhex(vault.register_host(password, recovery)["registration_id"])
        vault.close()

        app = QApplication([])
        server = ServiceEventServer()
        if not server.available:
            raise RuntimeError("Could not listen on the user-restricted service pipe")
        window = QWidget()
        window.setWindowFlags(Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        window.setWindowOpacity(0.0)
        window.resize(1, 1)
        window.move(-10000, -10000)

        service_arrival = None
        volume_arrival = None
        unlock_scheduled = False
        failure = None

        def try_unlock() -> None:
            nonlocal opened, failure
            if running_service_pid() is None:
                failure = "Service stopped before trusted-host unlock"
                app.quit()
                return
            try:
                candidate = volume_arrival[0] / folder.name / "vault"
                opened = Container._unlock_registered_host(candidate)
                opened.verify()
                output = local_folder / "unlocked.bin"
                opened.read_file("sample.bin", output)
                if hashlib.sha256(output.read_bytes()).digest() != expected:
                    raise RuntimeError("Automatically unlocked data did not match")
                print("AUTO_UNLOCK: verified service and volume arrival opened the host MEK envelope", flush=True)
            except Exception as exc:
                failure = f"{type(exc).__name__}: {exc}"
            app.quit()

        def schedule_if_correlated() -> None:
            nonlocal unlock_scheduled
            if (unlock_scheduled or service_arrival is None or volume_arrival is None or
                    abs(service_arrival - volume_arrival[1]) > 15):
                return
            unlock_scheduled = True
            QTimer.singleShot(0, try_unlock)

        def on_service(action: str) -> None:
            nonlocal service_arrival
            print(f"SERVICE EVENT {action}", flush=True)
            if action == "arrival":
                service_arrival = time.monotonic()
                schedule_if_correlated()

        def on_volume(action: str, drives: frozenset[str]) -> None:
            nonlocal volume_arrival
            if action != "arrival":
                return
            for letter in drives:
                mounted = Path(letter + ":\\")
                if _volume_guid(mounted) == guid:
                    print(f"MATCHED VOLUME ARRIVAL {letter}:", flush=True)
                    volume_arrival = (mounted, time.monotonic())
                    schedule_if_correlated()

        server.device_event.connect(on_service)
        monitor = WindowsVolumeFilter(on_volume)
        app.installNativeEventFilter(monitor)
        window.show()
        print("READY: remove and reconnect the registered test USB once", flush=True)
        QTimer.singleShot(args.seconds * 1000, app.quit)
        app.exec()
        if failure is not None:
            raise RuntimeError(failure)
        if opened is None:
            raise RuntimeError("Correlated arrival did not unlock the test vault")
        print("PASS: installed service, actual USB arrival, CNG proof, DPAPI, MEK, file integrity", flush=True)
        return 0
    finally:
        if server is not None:
            server.close()
        if opened is not None:
            opened.close()
        if vault is not None:
            if registration_id is not None:
                HostSecretStore().delete(vault.cid, registration_id)
                CngSigningKey(key_name(vault.cid, registration_id)).delete()
            vault.close()
        if prior_local_app_data is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = prior_local_app_data
        mounted = _mounted_root(guid)
        if mounted is not None:
            _cleanup(mounted / folder.name, mounted, token)
        _cleanup(local_folder, local_parent, token)


if __name__ == "__main__":
    raise SystemExit(main())
