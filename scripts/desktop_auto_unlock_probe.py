"""Verify the real desktop auto-unlocks a disposable registered USB vault."""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import tempfile
from pathlib import Path

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QApplication

from secure_pendrive.desktop import VaultWindow
from secure_pendrive.device_events import WindowsVolumeFilter
from secure_pendrive.engine import Container
from secure_pendrive.host_binding import HostBindingStore, binding_for
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, key_name
from secure_pendrive.service_ipc import running_service_pid

from .physical_usb_smoke import _MARKER, _PREFIX, _cleanup, _removable_root
from .trusted_host_arrival_probe import _mounted_root, _volume_guid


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
        raise RuntimeError("Could not identify the USB volume")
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
    window = None
    registration_id = None
    try:
        password = secrets.token_urlsafe(12)
        vault, recovery = Container.create(folder / "vault", password)
        source = local_folder / "sample.bin"
        source.write_bytes(secrets.token_bytes(1024))
        expected = hashlib.sha256(source.read_bytes()).digest()
        vault.import_file(source, "sample.bin")
        registration_id = bytes.fromhex(vault.register_host(password, recovery)["registration_id"])
        binding = binding_for(vault)
        HostBindingStore().save(binding)
        if binding.path_on_drive(str(root)[0]) != vault.root:
            raise RuntimeError("Saved host binding did not resolve to the test vault")
        vault.close()

        app = QApplication([])
        window = VaultWindow()
        if not window.service_events.available:
            raise RuntimeError("Desktop could not listen on the restricted service pipe")
        window.setWindowFlags(Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        window.setWindowOpacity(0.0)
        window.resize(1, 1)
        window.move(-10000, -10000)
        window.service_events.device_event.connect(lambda action: print(f"SERVICE EVENT {action}", flush=True))
        monitor = WindowsVolumeFilter(lambda action, drives: print(
            f"VOLUME EVENT {action} {','.join(sorted(drives))}", flush=True))
        app.installNativeEventFilter(monitor)
        window.show()

        result = []
        def inspect_session() -> None:
            if window.vault is None:
                return
            try:
                if not window.auto_unlocked:
                    raise RuntimeError("Desktop opened without the trusted-host path")
                window.vault.verify()
                output = local_folder / "opened.bin"
                window.vault.read_file("sample.bin", output)
                if hashlib.sha256(output.read_bytes()).digest() != expected:
                    raise RuntimeError("Desktop auto-unlocked file did not match")
                result.append("PASS")
                print("PASS: desktop auto-unlocked the registered USB vault after service and volume arrival", flush=True)
            except Exception as exc:
                result.append(f"{type(exc).__name__}: {exc}")
            app.quit()

        timer = QTimer(window)
        timer.setInterval(100)
        timer.timeout.connect(inspect_session)
        timer.start()
        print("READY: remove and reconnect the bound test USB once", flush=True)
        QTimer.singleShot(args.seconds * 1000, app.quit)
        app.exec()
        if result != ["PASS"]:
            raise RuntimeError(result[0] if result else "Desktop did not auto-unlock on arrival")
        return 0
    finally:
        if window is not None:
            window.lock()
            window.service_events.close()
            app.removeNativeEventFilter(window.volume_filter)
            app.removeEventFilter(window)
            window.close()
        if vault is not None:
            if registration_id is not None:
                HostBindingStore().delete(vault.cid.hex())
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
