"""Verify the desktop session locks when a disposable USB vault is removed."""

from __future__ import annotations

import argparse
import secrets

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QApplication

from secure_pendrive.desktop import VaultWindow
from secure_pendrive.device_events import WindowsVolumeFilter
from secure_pendrive.engine import Container

from .physical_usb_smoke import _MARKER, _PREFIX, _cleanup, _removable_root


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("drive", help="Mounted removable drive root, for example F:\\")
    parser.add_argument("--seconds", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 300:
        parser.error("Duration must be 1–300 seconds")
    root = _removable_root(args.drive)
    letter = str(root)[0]
    token = secrets.token_hex(16)
    folder = root / (_PREFIX + token)
    folder.mkdir()
    (folder / _MARKER).write_text(token, encoding="ascii")
    vault = None
    window = None
    try:
        vault, _recovery = Container.create(folder / "vault", secrets.token_urlsafe(12))
        app = QApplication([])
        # Closing the app's own "vault was locked" message must not end the probe.
        app.setQuitOnLastWindowClosed(False)
        window = VaultWindow()
        window.vault = vault
        window.root = vault.root
        window.guard = vault.guard
        window.setWindowFlags(Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        window.setWindowOpacity(0.0)
        window.resize(1, 1)
        window.move(-10000, -10000)

        events = []
        def finish_lock() -> None:
            window.lock()
            print("LOCKED desktop session", flush=True)
            if "arrival" in events:
                app.quit()

        window._finish_volume_lock = finish_lock

        def observe(action: str, drives: frozenset[str]) -> None:
            if letter in drives:
                events.append(action)
                print(f"EVENT {action} {letter}:", flush=True)
                if action == "arrival" and vault.closed:
                    app.quit()

        monitor = WindowsVolumeFilter(observe)
        app.installNativeEventFilter(monitor)
        window.show()
        print(f"READY: disposable vault open on {letter}:; remove and reconnect the drive once", flush=True)
        QTimer.singleShot(args.seconds * 1000, app.quit)
        app.exec()
        if not vault.closed or "removal" not in events or "arrival" not in events:
            raise RuntimeError(f"Physical lock test incomplete: closed={vault.closed}, events={events}")
        print("PASS: removal locked the desktop vault before reconnection", flush=True)
        return 0
    finally:
        if window is not None:
            window.service_events.close()
        if vault is not None:
            vault.close()
        _cleanup(folder, root, token)


if __name__ == "__main__":
    raise SystemExit(main())
